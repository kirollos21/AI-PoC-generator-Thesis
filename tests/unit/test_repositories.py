"""
Unit tests for database repositories.

Tests for VulnerabilityRepository, SourceCodeRepository,
ExploitAttemptRepository, and AuditLogRepository.
"""

import pytest
from datetime import datetime

from src.data_ingestion.knowledge_module.repository import (
    VulnerabilityRepository,
    SourceCodeRepository,
    ExploitAttemptRepository,
    AuditLogRepository,
)


class TestVulnerabilityRepository:
    """Test VulnerabilityRepository operations."""

    @pytest.mark.asyncio
    async def test_create_vulnerability(self, async_vulnerability_repo, test_async_db_session):
        """Test creating a vulnerability."""
        vuln_data = {
            "cve_id": "CVE-2023-TEST-0001",
            "summary": "Test SQL injection vulnerability",
            "description": "A SQL injection exists in the login form",
            "vulnerability_type": "SQLi",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
        }

        vuln = await async_vulnerability_repo.create(vuln_data)
        await test_async_db_session.commit()

        assert vuln.id is not None
        assert vuln.cve_id == "CVE-2023-TEST-0001"
        assert vuln.severity == "CRITICAL"

    @pytest.mark.asyncio
    async def test_get_by_cve_id(self, async_vulnerability_repo, test_async_db_session):
        """Test retrieving vulnerability by CVE ID."""
        # Create vulnerability
        vuln_data = {"cve_id": "CVE-2023-TEST-0002", "summary": "Test vulnerability"}
        await async_vulnerability_repo.create(vuln_data)
        await test_async_db_session.commit()

        # Retrieve it
        retrieved = await async_vulnerability_repo.get_by_cve_id("CVE-2023-TEST-0002")

        assert retrieved is not None
        assert retrieved.cve_id == "CVE-2023-TEST-0002"

    @pytest.mark.asyncio
    async def test_get_nonexistent_cve(self, async_vulnerability_repo):
        """Test retrieving non-existent CVE."""
        result = await async_vulnerability_repo.get_by_cve_id("CVE-9999-9999")

        assert result is None

    @pytest.mark.asyncio
    async def test_update_vulnerability(self, async_vulnerability_repo, test_async_db_session):
        """Test updating vulnerability."""
        # Create vulnerability
        vuln_data = {"cve_id": "CVE-2023-TEST-0003", "severity": "MEDIUM"}
        await async_vulnerability_repo.create(vuln_data)
        await test_async_db_session.commit()

        # Update it
        updated = await async_vulnerability_repo.update(
            "CVE-2023-TEST-0003",
            {"severity": "HIGH", "cvss_score": 7.5}
        )
        await test_async_db_session.commit()

        assert updated is not None
        assert updated.severity == "HIGH"
        assert updated.cvss_score == 7.5

    @pytest.mark.asyncio
    async def test_delete_vulnerability(self, async_vulnerability_repo, test_async_db_session):
        """Test deleting vulnerability."""
        # Create vulnerability
        vuln_data = {"cve_id": "CVE-2023-TEST-0004", "summary": "To be deleted"}
        await async_vulnerability_repo.create(vuln_data)
        await test_async_db_session.commit()

        # Delete it
        deleted = await async_vulnerability_repo.delete("CVE-2023-TEST-0004")
        await test_async_db_session.commit()

        assert deleted is True

        # Verify it's gone
        result = await async_vulnerability_repo.get_by_cve_id("CVE-2023-TEST-0004")
        assert result is None

    @pytest.mark.asyncio
    async def test_list_by_type(self, async_vulnerability_repo, test_async_db_session):
        """Test listing vulnerabilities by type."""
        # Create multiple vulnerabilities
        for i in range(3):
            vuln_data = {
                "cve_id": f"CVE-2023-TEST-{1000 + i}",
                "vulnerability_type": "SQLi",
                "summary": f"Test SQLi {i}",
            }
            await async_vulnerability_repo.create(vuln_data)

        await test_async_db_session.commit()

        # List SQLi vulnerabilities
        sqli_vulns = await async_vulnerability_repo.list_by_type("SQLi", limit=10)

        assert len(sqli_vulns) == 3
        for vuln in sqli_vulns:
            assert vuln.vulnerability_type == "SQLi"

    @pytest.mark.asyncio
    async def test_list_by_severity(self, async_vulnerability_repo, test_async_db_session):
        """Test listing vulnerabilities by severity."""
        # Create vulnerabilities with different severities
        severities = ["CRITICAL", "HIGH", "MEDIUM"]
        for i, sev in enumerate(severities):
            vuln_data = {
                "cve_id": f"CVE-2023-TEST-{2000 + i}",
                "severity": sev,
            }
            await async_vulnerability_repo.create(vuln_data)

        await test_async_db_session.commit()

        # List critical vulnerabilities
        critical = await async_vulnerability_repo.list_by_severity("CRITICAL")

        assert len(critical) == 1
        assert critical[0].severity == "CRITICAL"

    @pytest.mark.asyncio
    async def test_search_vulnerabilities(self, async_vulnerability_repo, test_async_db_session):
        """Test searching vulnerabilities."""
        # Create vulnerabilities
        vuln_data = {
            "cve_id": "CVE-2023-TEST-3000",
            "summary": "SQL injection in authentication",
            "description": "Authentication bypass via SQL injection",
        }
        await async_vulnerability_repo.create(vuln_data)
        await test_async_db_session.commit()

        # Search for "injection"
        results = await async_vulnerability_repo.search("injection")

        assert len(results) > 0
        assert any("injection" in (v.description or "").lower() for v in results)


class TestSourceCodeRepository:
    """Test SourceCodeRepository operations."""

    @pytest.mark.asyncio
    async def test_create_source_code(self, source_code_repo, test_db_session):
        """Test creating source code record."""
        code_data = {
            "cve_id": "CVE-2023-TEST-0001",
            "repository_url": "https://github.com/test/repo",
            "file_path": "src/auth/login.py",
            "file_name": "login.py",
            "language": "python",
            "source_code": "def login(username, password):\n    pass",
            "vulnerable_function": "login",
        }

        code = await source_code_repo.create(code_data)
        test_db_session.commit()

        assert code.id is not None
        assert code.cve_id == "CVE-2023-TEST-0001"
        assert code.language == "python"

    @pytest.mark.asyncio
    async def test_get_by_cve_id(self, source_code_repo, test_db_session):
        """Test retrieving source code by CVE ID."""
        # Create multiple source code records for same CVE
        for i in range(2):
            code_data = {
                "cve_id": "CVE-2023-TEST-0002",
                "file_name": f"file{i}.py",
            }
            await source_code_repo.create(code_data)

        test_db_session.commit()

        # Retrieve all for this CVE
        codes = await source_code_repo.get_by_cve_id("CVE-2023-TEST-0002")

        assert len(codes) == 2


class TestExploitAttemptRepository:
    """Test ExploitAttemptRepository operations."""

    @pytest.mark.asyncio
    async def test_create_exploit_attempt(self, exploit_attempt_repo, test_db_session):
        """Test creating exploit attempt."""
        attempt_data = {
            "cve_id": "CVE-2023-TEST-0001",
            "attempt_number": 1,
            "exploit_code": "import requests\nrequests.post(...)",
            "exploit_language": "python",
            "validation_status": "pending",
        }

        attempt = await exploit_attempt_repo.create(attempt_data)
        test_db_session.commit()

        assert attempt.id is not None
        assert attempt.attempt_number == 1
        assert attempt.validation_status == "pending"

    @pytest.mark.asyncio
    async def test_get_by_cve_id(self, exploit_attempt_repo, test_db_session):
        """Test retrieving exploit attempts by CVE."""
        # Create multiple attempts
        for i in range(3):
            attempt_data = {
                "cve_id": "CVE-2023-TEST-0002",
                "attempt_number": i + 1,
                "validation_status": "completed",
            }
            await exploit_attempt_repo.create(attempt_data)

        test_db_session.commit()

        # Retrieve all attempts
        attempts = await exploit_attempt_repo.get_by_cve_id("CVE-2023-TEST-0002")

        assert len(attempts) == 3
        assert attempts[0].attempt_number == 1

    @pytest.mark.asyncio
    async def test_get_successful_attempts(self, exploit_attempt_repo, test_db_session):
        """Test retrieving successful exploit attempts."""
        # Create mix of successful and failed attempts
        for i in range(3):
            attempt_data = {
                "cve_id": "CVE-2023-TEST-0003",
                "attempt_number": i + 1,
                "is_successful": i == 2,  # Only last one succeeds
                "validation_status": "completed",
            }
            await exploit_attempt_repo.create(attempt_data)

        test_db_session.commit()

        # Get successful attempts
        successful = await exploit_attempt_repo.get_successful_attempts("CVE-2023-TEST-0003")

        assert len(successful) == 1
        assert successful[0].attempt_number == 3

    @pytest.mark.asyncio
    async def test_update_status(self, exploit_attempt_repo, test_db_session):
        """Test updating exploit attempt status."""
        # Create attempt
        attempt_data = {
            "cve_id": "CVE-2023-TEST-0004",
            "attempt_number": 1,
            "validation_status": "pending",
        }
        attempt = await exploit_attempt_repo.create(attempt_data)
        test_db_session.commit()

        # Update status
        evidence = {"http_status": 200, "response": "Success"}
        updated = await exploit_attempt_repo.update_status(
            attempt.id,
            "success",
            evidence
        )
        test_db_session.commit()

        assert updated is not None
        assert updated.validation_status == "success"
        assert updated.validation_evidence == evidence


class TestAuditLogRepository:
    """Test AuditLogRepository operations."""

    @pytest.mark.asyncio
    async def test_log_event(self, audit_log_repo, test_db_session):
        """Test logging audit event."""
        log = await audit_log_repo.log_event(
            event_type="cve_scraped",
            event_category="scraping",
            event_description="CVE data scraped from NVD",
            cve_id="CVE-2023-TEST-0001",
            agent_id="nvd_scraper",
            event_data={"source": "nvd", "duration": 1.5},
            severity="info",
            success=True,
        )
        test_db_session.commit()

        assert log.id is not None
        assert log.event_type == "cve_scraped"
        assert log.cve_id == "CVE-2023-TEST-0001"

    @pytest.mark.asyncio
    async def test_get_logs_by_cve(self, audit_log_repo, test_db_session):
        """Test retrieving audit logs by CVE."""
        # Create multiple logs
        for i in range(3):
            await audit_log_repo.log_event(
                event_type=f"event_{i}",
                event_category="testing",
                event_description=f"Test event {i}",
                cve_id="CVE-2023-TEST-0002",
            )

        test_db_session.commit()

        # Retrieve logs
        logs = await audit_log_repo.get_logs_by_cve("CVE-2023-TEST-0002")

        assert len(logs) == 3

    @pytest.mark.asyncio
    async def test_log_error_event(self, audit_log_repo, test_db_session):
        """Test logging error event."""
        log = await audit_log_repo.log_event(
            event_type="scraping_failed",
            event_category="scraping",
            event_description="Failed to scrape CVE",
            severity="error",
            success=False,
            error_message="Connection timeout",
        )
        test_db_session.commit()

        assert log.success is False
        assert log.error_message == "Connection timeout"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
