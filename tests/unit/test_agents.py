"""
Unit tests for specialized agents.

Tests Scraper, Analyzer, Generator, Validator, and Reporting agents.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.agents.scraper_agent import ScraperAgent
from src.agents.analyzer_agent import AnalyzerAgent, AnalysisResult, AttackVector
from src.agents.generator_agent import GeneratorAgent
from src.agents.validator_agent import ValidatorAgent
from src.agents.reporting_agent import ReportingAgent
from src.communication.protocol import (
    ActionType,
    RequestMessage,
    create_request,
)


class TestScraperAgent:
    """Test Scraper Agent functionality."""

    def test_scraper_capabilities(self):
        """Test scraper agent capabilities."""
        agent = ScraperAgent()
        capabilities = agent.get_capabilities()

        assert len(capabilities) == 3
        actions = [cap.action for cap in capabilities]
        assert ActionType.SCRAPE_CVE.value in actions
        assert ActionType.SCRAPE_GITHUB.value in actions
        assert ActionType.SCRAPE_REFERENCES.value in actions

    @pytest.mark.asyncio
    async def test_scrape_cve_request(self):
        """Test handling scrape CVE request."""
        agent = ScraperAgent()

        # Mock the scrapers
        agent.nvd_scraper = AsyncMock()
        agent.nvd_scraper.scrape_cve = AsyncMock(return_value={
            "cve_id": "CVE-2023-0001",
            "severity": "HIGH",
            "cvss_score": 7.5,
        })

        agent.vuln_repo = None  # Skip database

        request = RequestMessage(
            sender="orchestrator",
            recipient="scraper-1",
            action=ActionType.SCRAPE_CVE,
            payload={"cve_id": "CVE-2023-0001"},
        )

        response = await agent._handle_scrape_cve(request)

        assert response is not None
        assert response.payload["cve_id"] == "CVE-2023-0001"


class TestAnalyzerAgent:
    """Test Analyzer Agent functionality."""

    def test_analyzer_capabilities(self):
        """Test analyzer agent capabilities."""
        agent = AnalyzerAgent()
        capabilities = agent.get_capabilities()

        assert len(capabilities) == 3
        actions = [cap.action for cap in capabilities]
        assert ActionType.ANALYZE_VULNERABILITY.value in actions
        assert ActionType.ANALYZE_SOURCE_CODE.value in actions
        assert ActionType.IDENTIFY_ATTACK_SURFACE.value in actions

    def test_analysis_result_model(self):
        """Test AnalysisResult model validation."""
        result = AnalysisResult(
            vulnerability_type="SQLi",
            severity_assessment="HIGH",
            attack_vectors=[
                AttackVector(
                    vector_type="SQL Injection",
                    description="Direct SQL injection via login form",
                    entry_point="/login",
                    complexity="LOW",
                )
            ],
            exploitable_functions=["login", "authenticate"],
            input_validation_gaps=["username parameter", "password field"],
            authentication_bypass_possible=True,
            exploit_strategy="Use blind SQL injection to extract data",
            confidence_score=0.9,
        )

        assert result.vulnerability_type == "SQLi"
        assert len(result.attack_vectors) == 1
        assert result.confidence_score == 0.9

    @pytest.mark.asyncio
    async def test_analyze_vulnerability_request(self):
        """Test handling analyze vulnerability request."""
        agent = AnalyzerAgent()

        # Mock LLM client
        agent.llm_client = MagicMock()

        cve_data = {
            "cve_id": "CVE-2023-0001",
            "vulnerability_type": "SQLi",
            "severity": "HIGH",
            "description": "SQL injection in login form",
        }

        request = RequestMessage(
            sender="orchestrator",
            recipient="analyzer-1",
            action=ActionType.ANALYZE_VULNERABILITY,
            payload={"cve_data": cve_data},
        )

        # Mock the LLM analysis
        with patch.object(agent, '_analyze_with_llm', new_callable=AsyncMock) as mock_analyze:
            mock_analyze.return_value = AnalysisResult(
                vulnerability_type="SQLi",
                severity_assessment="HIGH",
                attack_vectors=[],
                exploit_strategy="SQL injection",
                confidence_score=0.8,
            )

            response = await agent._handle_analyze_vulnerability(request)

            assert response is not None
            assert response.payload["cve_id"] == "CVE-2023-0001"
            assert "analysis" in response.payload


class TestGeneratorAgent:
    """Test Generator Agent functionality."""

    def test_generator_capabilities(self):
        """Test generator agent capabilities."""
        agent = GeneratorAgent()
        capabilities = agent.get_capabilities()

        assert len(capabilities) == 2
        actions = [cap.action for cap in capabilities]
        assert ActionType.GENERATE_EXPLOIT.value in actions
        assert ActionType.REFINE_EXPLOIT.value in actions

    def test_generate_sqli_exploit(self):
        """Test SQL injection exploit generation."""
        agent = GeneratorAgent()

        analysis = {
            "vulnerability_type": "SQLi",
            "exploit_strategy": "SQL injection via login form",
        }

        exploit = agent._generate_sqli_exploit(
            cve_id="CVE-2023-0001",
            analysis=analysis,
            target_url="http://localhost:8080/login",
        )

        assert exploit["type"] == "sql_injection"
        assert exploit["language"] == "python"
        assert "#!/usr/bin/env python3" in exploit["code"]
        assert "CVE-2023-0001" in exploit["code"]

    def test_generate_xss_exploit(self):
        """Test XSS exploit generation."""
        agent = GeneratorAgent()

        analysis = {"exploit_strategy": "XSS via comment field"}

        exploit = agent._generate_xss_exploit(
            cve_id="CVE-2023-0002",
            analysis=analysis,
            target_url="http://localhost:8080/comment",
        )

        assert exploit["type"] == "xss"
        assert exploit["language"] == "html"
        assert "<script>" in exploit["code"]

    def test_generate_rce_exploit(self):
        """Test RCE exploit generation."""
        agent = GeneratorAgent()

        analysis = {"exploit_strategy": "Remote code execution"}

        exploit = agent._generate_rce_exploit(
            cve_id="CVE-2023-0003",
            analysis=analysis,
            target_url="http://localhost:8080/exec",
        )

        assert exploit["type"] == "rce"
        assert exploit["language"] == "python"
        assert "Remote Code Execution" in exploit["code"]


class TestValidatorAgent:
    """Test Validator Agent functionality."""

    def test_validator_capabilities(self):
        """Test validator agent capabilities."""
        agent = ValidatorAgent()
        capabilities = agent.get_capabilities()

        assert len(capabilities) == 2
        actions = [cap.action for cap in capabilities]
        assert ActionType.SETUP_ENVIRONMENT.value in actions
        assert ActionType.VALIDATE_EXPLOIT.value in actions

    def test_check_success_indicators(self):
        """Test success indicator checking."""
        agent = ValidatorAgent()

        # Test successful indicators
        indicators = agent._check_success_indicators(
            stdout="EXPLOITATION SUCCESSFUL!",
            stderr="",
            exit_code=0,
        )

        assert indicators["success"] is True
        assert indicators["exit_code_zero"] is True
        assert len(indicators["keywords_found"]) > 0

        # Test failed indicators
        indicators = agent._check_success_indicators(
            stdout="Error: connection failed",
            stderr="Timeout",
            exit_code=1,
        )

        assert indicators["success"] is False
        assert indicators["exit_code_zero"] is False

    def test_get_default_image(self):
        """Test default Docker image selection."""
        agent = ValidatorAgent()

        assert "mysql" in agent._get_default_image("SQLi")
        assert "nginx" in agent._get_default_image("XSS")
        assert "python" in agent._get_default_image("RCE")


class TestReportingAgent:
    """Test Reporting Agent functionality."""

    def test_reporting_capabilities(self):
        """Test reporting agent capabilities."""
        agent = ReportingAgent()
        capabilities = agent.get_capabilities()

        assert len(capabilities) == 1
        assert capabilities[0].action == ActionType.GENERATE_REPORT.value

    def test_generate_executive_summary(self):
        """Test executive summary generation."""
        agent = ReportingAgent()

        workflow_data = {
            "vulnerability_data": {
                "cve_id": "CVE-2023-0001",
                "severity": "HIGH",
                "cvss_score": 7.5,
                "vulnerability_type": "SQLi",
                "description": "SQL injection in login form allows authentication bypass",
            },
            "validation_result": {
                "success": True,
            },
        }

        summary = agent._generate_executive_summary(workflow_data)

        assert "CVE-2023-0001" in summary
        assert "HIGH" in summary
        assert "7.5" in summary
        assert "SQLi" in summary

    def test_format_attack_vectors(self):
        """Test attack vector formatting."""
        agent = ReportingAgent()

        vectors = [
            {
                "vector_type": "SQL Injection",
                "description": "Direct injection via login",
                "entry_point": "/login",
                "complexity": "LOW",
            }
        ]

        formatted = agent._format_attack_vectors(vectors)

        assert "SQL Injection" in formatted
        assert "/login" in formatted
        assert "LOW" in formatted

    def test_generate_markdown_report(self):
        """Test markdown report generation."""
        agent = ReportingAgent()

        workflow_data = {
            "workflow_id": "test-workflow",
            "status": "completed",
            "vulnerability_data": {
                "cve_id": "CVE-2023-0001",
                "severity": "HIGH",
                "cvss_score": 7.5,
                "description": "Test vulnerability",
            },
            "analysis": {
                "vulnerability_type": "SQLi",
                "exploit_strategy": "SQL injection",
                "confidence_score": 0.9,
            },
            "exploit": {
                "type": "sql_injection",
                "language": "python",
                "code": "# Exploit code here",
                "usage": "python exploit.py",
            },
            "validation_result": {
                "success": True,
                "evidence": {},
            },
        }

        report = agent._generate_markdown_report("CVE-2023-0001", workflow_data)

        assert "# Security Report: CVE-2023-0001" in report
        assert "Executive Summary" in report
        assert "Vulnerability Details" in report
        assert "Exploit Documentation" in report
        assert "Validation Evidence" in report
        assert "Remediation Guidance" in report


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
