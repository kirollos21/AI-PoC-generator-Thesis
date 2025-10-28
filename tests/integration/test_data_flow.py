"""
Integration tests for complete data flow.

Tests the complete workflow from scraping CVE data to storing
in database with caching and vector embeddings.
"""

import pytest
from unittest.mock import AsyncMock, patch

from src.communication.redis_client import RedisClient
from src.data_ingestion.knowledge_module.repository import (
    VulnerabilityRepository,
    SourceCodeRepository,
    AuditLogRepository,
)
from src.data_ingestion.scrapers.nvd_scraper import NVDScraper
from src.data_ingestion.scrapers.github_scraper import GitHubScraper
from tests.fixtures.sample_cves.sample_cve_data import (
    MOCK_NVD_RESPONSE_SQLI,
    SAMPLE_SOURCE_CODE_SQLI,
)


@pytest.mark.integration
class TestCompleteDataFlow:
    """Test complete data ingestion flow."""

    @pytest.mark.asyncio
    async def test_nvd_to_database_flow(
        self,
        test_async_db_session,
        mock_nvd_response,
    ):
        """Test complete flow: NVD API → Database."""
        # Setup repository
        vuln_repo = VulnerabilityRepository(test_async_db_session)
        audit_repo = AuditLogRepository(test_async_db_session)

        # Mock NVD scraper response
        with patch('src.data_ingestion.scrapers.nvd_scraper.NVDScraper.get') as mock_get:
            mock_response = AsyncMock()
            mock_response.json.return_value = mock_nvd_response
            mock_response.status_code = 200
            mock_get.return_value = mock_response

            # Scrape CVE
            async with NVDScraper() as scraper:
                cve_data = await scraper.scrape_cve("CVE-2023-TEST-0001")

            # Store in database
            vuln = await vuln_repo.create(cve_data)
            await test_async_db_session.commit()

            # Log the event
            await audit_repo.log_event(
                event_type="cve_ingested",
                event_category="scraping",
                event_description=f"CVE {vuln.cve_id} ingested from NVD",
                cve_id=vuln.cve_id,
                success=True,
            )
            await test_async_db_session.commit()

            # Verify data was stored correctly
            retrieved = await vuln_repo.get_by_cve_id("CVE-2023-TEST-0001")
            assert retrieved is not None
            assert retrieved.cve_id == "CVE-2023-TEST-0001"
            assert retrieved.cvss_score == 9.8
            assert retrieved.vulnerability_type == "SQLi"

            # Verify audit log
            logs = await audit_repo.get_logs_by_cve("CVE-2023-TEST-0001")
            assert len(logs) > 0

    @pytest.mark.asyncio
    async def test_multi_source_aggregation(
        self,
        test_async_db_session,
        mock_nvd_response,
        mock_github_advisory,
    ):
        """Test aggregating data from multiple sources."""
        vuln_repo = VulnerabilityRepository(test_async_db_session)

        # Mock NVD data
        with patch('src.data_ingestion.scrapers.nvd_scraper.NVDScraper.get') as mock_get:
            mock_response = AsyncMock()
            mock_response.json.return_value = mock_nvd_response
            mock_response.status_code = 200
            mock_get.return_value = mock_response

            async with NVDScraper() as nvd_scraper:
                nvd_data = await nvd_scraper.scrape_cve("CVE-2023-TEST-0001")

        # Store NVD data
        vuln = await vuln_repo.create(nvd_data)
        await test_async_db_session.commit()

        # Mock GitHub data
        with patch('src.data_ingestion.scrapers.github_scraper.GitHubScraper.post') as mock_post:
            mock_response = AsyncMock()
            mock_response.json.return_value = mock_github_advisory
            mock_response.status_code = 200
            mock_post.return_value = mock_response

            async with GitHubScraper(github_token="test_token") as gh_scraper:
                gh_data = await gh_scraper.scrape_advisory_by_cve("CVE-2023-TEST-0001")

        # Update vulnerability with GitHub data
        if gh_data:
            await vuln_repo.update(
                "CVE-2023-TEST-0001",
                {"github_advisory_data": gh_data}
            )
            await test_async_db_session.commit()

        # Verify both data sources are stored
        updated = await vuln_repo.get_by_cve_id("CVE-2023-TEST-0001")
        assert updated.nvd_data is not None
        assert updated.github_advisory_data is not None

    @pytest.mark.asyncio
    async def test_source_code_storage(
        self,
        test_async_db_session,
    ):
        """Test storing source code references."""
        code_repo = SourceCodeRepository(test_async_db_session)

        # Store source code
        code = await code_repo.create(SAMPLE_SOURCE_CODE_SQLI)
        await test_async_db_session.commit()

        # Retrieve and verify
        codes = await code_repo.get_by_cve_id("CVE-2023-TEST-0001")
        assert len(codes) == 1
        assert codes[0].vulnerable_function == "login"
        assert "SQL INJECTION" in codes[0].source_code

    @pytest.mark.asyncio
    async def test_complete_vulnerability_package(
        self,
        test_async_db_session,
        mock_nvd_response,
    ):
        """Test storing complete vulnerability package."""
        vuln_repo = VulnerabilityRepository(test_async_db_session)
        code_repo = SourceCodeRepository(test_async_db_session)
        audit_repo = AuditLogRepository(test_async_db_session)

        # 1. Scrape and store vulnerability
        with patch('src.data_ingestion.scrapers.nvd_scraper.NVDScraper.get') as mock_get:
            mock_response = AsyncMock()
            mock_response.json.return_value = mock_nvd_response
            mock_response.status_code = 200
            mock_get.return_value = mock_response

            async with NVDScraper() as scraper:
                cve_data = await scraper.scrape_cve("CVE-2023-TEST-0001")

        vuln = await vuln_repo.create(cve_data)
        await test_async_db_session.commit()

        # 2. Store source code
        code = await code_repo.create(SAMPLE_SOURCE_CODE_SQLI)
        await test_async_db_session.commit()

        # 3. Log everything
        await audit_repo.log_event(
            event_type="vulnerability_package_created",
            event_category="ingestion",
            event_description="Complete vulnerability package created",
            cve_id=vuln.cve_id,
            event_data={
                "has_nvd_data": True,
                "has_source_code": True,
                "vulnerability_type": vuln.vulnerability_type,
            },
        )
        await test_async_db_session.commit()

        # 4. Verify everything is linked
        vuln_check = await vuln_repo.get_by_cve_id("CVE-2023-TEST-0001")
        code_check = await code_repo.get_by_cve_id("CVE-2023-TEST-0001")
        logs_check = await audit_repo.get_logs_by_cve("CVE-2023-TEST-0001")

        assert vuln_check is not None
        assert len(code_check) > 0
        assert len(logs_check) > 0


@pytest.mark.integration
class TestCachingFlow:
    """Test caching workflow."""

    @pytest.mark.asyncio
    async def test_cve_caching(self, test_redis_client):
        """Test CVE data caching."""
        from src.communication.redis_client import get_cve_cache_key, CVE_CACHE_TTL

        cve_id = "CVE-2023-TEST-0001"
        cache_key = get_cve_cache_key(cve_id)

        # Store data in cache
        cve_data = {
            "cve_id": cve_id,
            "severity": "HIGH",
            "cvss_score": 7.5,
        }

        success = await test_redis_client.set_async(cache_key, cve_data, ttl=CVE_CACHE_TTL)
        assert success is True

        # Retrieve from cache
        cached = await test_redis_client.get_async(cache_key)
        assert cached is not None
        assert cached["cve_id"] == cve_id
        assert cached["cvss_score"] == 7.5

    @pytest.mark.asyncio
    async def test_cache_miss_database_fallback(
        self,
        test_async_db_session,
        test_redis_client,
    ):
        """Test fallback to database on cache miss."""
        from src.communication.redis_client import get_cve_cache_key

        vuln_repo = VulnerabilityRepository(test_async_db_session)
        cve_id = "CVE-2023-TEST-CACHE"
        cache_key = get_cve_cache_key(cve_id)

        # Create vulnerability in database
        vuln_data = {
            "cve_id": cve_id,
            "summary": "Test caching",
            "severity": "MEDIUM",
        }
        await vuln_repo.create(vuln_data)
        await test_async_db_session.commit()

        # Check cache (should miss)
        cached = await test_redis_client.get_async(cache_key)
        assert cached is None

        # Fallback to database
        from_db = await vuln_repo.get_by_cve_id(cve_id)
        assert from_db is not None

        # Store in cache for next time
        cache_data = {
            "cve_id": from_db.cve_id,
            "severity": from_db.severity,
            "summary": from_db.summary,
        }
        await test_redis_client.set_async(cache_key, cache_data)

        # Now should hit cache
        cached = await test_redis_client.get_async(cache_key)
        assert cached is not None
        assert cached["cve_id"] == cve_id


@pytest.mark.integration
class TestErrorRecovery:
    """Test error handling and recovery."""

    @pytest.mark.asyncio
    async def test_partial_failure_recovery(
        self,
        test_async_db_session,
    ):
        """Test recovery from partial failures."""
        vuln_repo = VulnerabilityRepository(test_async_db_session)
        audit_repo = AuditLogRepository(test_async_db_session)

        # Attempt 1: Success
        vuln_data = {
            "cve_id": "CVE-2023-TEST-RECOVERY",
            "summary": "Test recovery",
        }
        vuln = await vuln_repo.create(vuln_data)
        await audit_repo.log_event(
            event_type="cve_ingested",
            event_category="scraping",
            event_description="Initial ingestion",
            cve_id=vuln.cve_id,
            success=True,
        )
        await test_async_db_session.commit()

        # Attempt 2: Failure (log only)
        await audit_repo.log_event(
            event_type="source_code_fetch_failed",
            event_category="scraping",
            event_description="Failed to fetch source code",
            cve_id=vuln.cve_id,
            success=False,
            error_message="Repository not found",
        )
        await test_async_db_session.commit()

        # Verify vulnerability still exists
        vuln_check = await vuln_repo.get_by_cve_id("CVE-2023-TEST-RECOVERY")
        assert vuln_check is not None

        # Verify both events logged
        logs = await audit_repo.get_logs_by_cve("CVE-2023-TEST-RECOVERY")
        assert len(logs) == 2
        assert logs[0].success is True or logs[1].success is True
        assert logs[0].success is False or logs[1].success is False


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
