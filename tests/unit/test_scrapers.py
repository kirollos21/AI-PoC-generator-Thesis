"""
Unit tests for data scrapers.

Tests for NVD scraper, GitHub scraper, and reference scraper.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.data_ingestion.scrapers.base_scraper import RateLimiter
from src.data_ingestion.scrapers.nvd_scraper import NVDScraper
from src.data_ingestion.scrapers.github_scraper import GitHubScraper
from src.data_ingestion.scrapers.reference_scraper import ReferenceScraper
from src.utils.exceptions import DataParseException, NVDAPIException, GitHubAPIException


# Rate Limiter Tests
class TestRateLimiter:
    """Test RateLimiter functionality."""

    @pytest.mark.asyncio
    async def test_rate_limiter_basic(self):
        """Test basic rate limiting."""
        limiter = RateLimiter(requests_per_second=10.0)

        # First request should pass immediately
        await limiter.acquire()
        assert limiter.last_request_time is not None

    @pytest.mark.asyncio
    async def test_rate_limiter_timing(self):
        """Test rate limiter enforces timing."""
        import time

        limiter = RateLimiter(requests_per_second=2.0)  # 2 requests per second

        start = time.time()
        await limiter.acquire()
        await limiter.acquire()  # Should wait ~0.5 seconds
        elapsed = time.time() - start

        # Should take at least 0.4 seconds (with some tolerance)
        assert elapsed >= 0.4


# NVD Scraper Tests
class TestNVDScraper:
    """Test NVD scraper functionality."""

    @pytest.mark.asyncio
    async def test_scraper_initialization(self):
        """Test scraper initializes correctly."""
        scraper = NVDScraper()
        await scraper.init()

        assert scraper.client is not None
        assert scraper._initialized is True

        await scraper.close()

    @pytest.mark.asyncio
    async def test_parse_cve_response(self, mock_nvd_response):
        """Test parsing NVD API response."""
        scraper = NVDScraper()

        result = scraper._parse_cve_response(mock_nvd_response, "CVE-2023-TEST-0001")

        assert result["cve_id"] == "CVE-2023-TEST-0001"
        assert result["vulnerability_type"] == "SQLi"
        assert result["cvss_score"] == 9.8
        assert result["severity"] == "CRITICAL"
        assert result["cwe_id"] == "CWE-89"

    @pytest.mark.asyncio
    async def test_extract_cvss_data(self):
        """Test CVSS data extraction."""
        scraper = NVDScraper()

        metrics_v31 = {
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "version": "3.1",
                        "baseScore": 9.8,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseSeverity": "CRITICAL"
                    }
                }
            ]
        }

        result = scraper._extract_cvss_data(metrics_v31)

        assert result["version"] == "3.1"
        assert result["score"] == 9.8
        assert result["severity"] == "CRITICAL"

    @pytest.mark.asyncio
    async def test_classify_vulnerability_type(self):
        """Test vulnerability type classification."""
        scraper = NVDScraper()

        # Test SQL injection
        vuln_type = scraper._classify_vulnerability_type(
            "CWE-89",
            "SQL injection vulnerability in login form"
        )
        assert vuln_type == "SQLi"

        # Test XSS
        vuln_type = scraper._classify_vulnerability_type(
            "CWE-79",
            "Cross-site scripting in comment section"
        )
        assert vuln_type == "XSS"

        # Test RCE
        vuln_type = scraper._classify_vulnerability_type(
            "CWE-94",
            "Remote code execution via file upload"
        )
        assert vuln_type == "RCE"

    @pytest.mark.asyncio
    @patch('src.data_ingestion.scrapers.nvd_scraper.NVDScraper.get')
    async def test_scrape_cve_success(self, mock_get, mock_nvd_response):
        """Test successful CVE scraping."""
        # Mock the HTTP response
        mock_response = AsyncMock()
        mock_response.json = MagicMock(return_value=mock_nvd_response)
        mock_response.status_code = 200
        mock_get.return_value = mock_response

        async with NVDScraper() as scraper:
            result = await scraper.scrape_cve("CVE-2023-TEST-0001")

            assert result["cve_id"] == "CVE-2023-TEST-0001"
            assert result["cvss_score"] == 9.8
            assert result["vulnerability_type"] == "SQLi"

    @pytest.mark.asyncio
    async def test_scrape_cve_not_found(self):
        """Test scraping CVE that doesn't exist."""
        scraper = NVDScraper()

        empty_response = {
            "resultsPerPage": 0,
            "totalResults": 0,
            "vulnerabilities": []
        }

        with pytest.raises(DataParseException) as exc_info:
            scraper._parse_cve_response(empty_response, "CVE-9999-9999")

        assert "not found" in str(exc_info.value).lower()


# GitHub Scraper Tests
class TestGitHubScraper:
    """Test GitHub scraper functionality."""

    @pytest.mark.asyncio
    async def test_scraper_initialization(self):
        """Test scraper initializes correctly."""
        scraper = GitHubScraper(github_token="test_token")
        await scraper.init()

        assert scraper.client is not None
        assert "Authorization" in scraper.client.headers

        await scraper.close()

    @pytest.mark.asyncio
    async def test_normalize_advisory_data(self, mock_github_advisory):
        """Test normalizing GitHub advisory data."""
        scraper = GitHubScraper()

        advisory = mock_github_advisory["data"]["securityAdvisories"]["nodes"][0]
        result = scraper._normalize_advisory_data(advisory, "CVE-2023-TEST-0001")

        assert result["cve_id"] == "CVE-2023-TEST-0001"
        assert result["ghsa_id"] == "GHSA-test-1234-5678"
        assert result["severity"] == "CRITICAL"
        assert len(result["affected_packages"]) == 1
        assert result["affected_packages"][0]["name"] == "webapp"

    @pytest.mark.asyncio
    @patch('src.data_ingestion.scrapers.github_scraper.GitHubScraper.post')
    async def test_scrape_advisory_by_cve_success(self, mock_post, mock_github_advisory):
        """Test successful advisory scraping."""
        mock_response = AsyncMock()
        mock_response.json = MagicMock(return_value=mock_github_advisory)
        mock_response.status_code = 200
        mock_post.return_value = mock_response

        async with GitHubScraper(github_token="test_token") as scraper:
            result = await scraper.scrape_advisory_by_cve("CVE-2023-TEST-0001")

            assert result is not None
            assert result["ghsa_id"] == "GHSA-test-1234-5678"

    @pytest.mark.asyncio
    @patch('src.data_ingestion.scrapers.github_scraper.GitHubScraper.post')
    async def test_scrape_advisory_not_found(self, mock_post):
        """Test scraping advisory that doesn't exist."""
        mock_response = AsyncMock()
        mock_response.json = MagicMock(return_value={
            "data": {
                "securityAdvisories": {
                    "nodes": []
                }
            }
        })
        mock_response.status_code = 200
        mock_post.return_value = mock_response

        async with GitHubScraper(github_token="test_token") as scraper:
            result = await scraper.scrape_advisory_by_cve("CVE-9999-9999")

            assert result is None


# Reference Scraper Tests
class TestReferenceScraper:
    """Test reference scraper functionality."""

    @pytest.mark.asyncio
    async def test_scraper_initialization(self):
        """Test scraper initializes correctly."""
        scraper = ReferenceScraper()
        await scraper.init()

        assert scraper.client is not None
        # Playwright initialization might fail in test environment, that's OK

        await scraper.close()

    @pytest.mark.asyncio
    async def test_needs_javascript_detection(self):
        """Test JavaScript requirement detection."""
        scraper = ReferenceScraper()

        # Should require JavaScript
        assert scraper._needs_javascript("https://jira.atlassian.net/browse/VULN-123")
        assert scraper._needs_javascript("https://docs.microsoft.com/security")

        # Should not require JavaScript
        assert not scraper._needs_javascript("https://example.com/advisory")

    @pytest.mark.asyncio
    @patch('src.data_ingestion.scrapers.reference_scraper.ReferenceScraper.get')
    async def test_scrape_static_page(self, mock_get):
        """Test static page scraping."""
        mock_response = AsyncMock()
        mock_response.text = """
        <html>
            <head><title>Security Advisory</title></head>
            <body>
                <article>
                    <h1>CVE-2023-TEST-0001</h1>
                    <p>A vulnerability exists in version 1.0.0</p>
                    <code>SELECT * FROM users</code>
                </article>
            </body>
        </html>
        """
        mock_response.status_code = 200
        mock_get.return_value = mock_response

        async with ReferenceScraper() as scraper:
            result = await scraper._scrape_static("https://example.com/advisory")

            assert result["title"] == "Security Advisory"
            assert "vulnerability" in result["content"].lower()
            assert len(result["code_blocks"]) > 0
            assert result["scrape_method"] == "static"

    @pytest.mark.asyncio
    async def test_extract_vulnerability_info(self):
        """Test vulnerability information extraction."""
        scraper = ReferenceScraper()

        scraped_data = {
            "url": "https://example.com/advisory",
            "title": "Security Advisory for CVE-2023-12345",
            "content": "CVE-2023-12345 affects version 1.0.0 and 1.1.0. A patch is available.",
        }

        result = await scraper.extract_vulnerability_info(scraped_data)

        assert "CVE-2023-12345" in result["cves_mentioned"]
        assert result["has_patch_info"] is True
        assert "1.0.0" in result["versions_mentioned"]


# Integration tests for data flow
class TestScraperIntegration:
    """Integration tests for scraper workflow."""

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_end_to_end_scraping_workflow(
        self,
        mock_nvd_response,
        mock_github_advisory,
        test_async_db_session
    ):
        """Test complete scraping workflow from CVE to database."""
        from src.data_ingestion.knowledge_module.repository import VulnerabilityRepository

        # This would be a full integration test
        # For now, we'll test the components work together

        repo = VulnerabilityRepository(test_async_db_session)

        # Create vulnerability from scraped data
        vuln_data = {
            "cve_id": "CVE-2023-TEST-0001",
            "summary": "Test vulnerability",
            "severity": "HIGH",
            "cvss_score": 7.5,
        }

        vuln = await repo.create(vuln_data)
        await test_async_db_session.commit()

        # Verify it was stored
        retrieved = await repo.get_by_cve_id("CVE-2023-TEST-0001")

        assert retrieved is not None
        assert retrieved.cve_id == "CVE-2023-TEST-0001"
        assert retrieved.severity == "HIGH"


# Error handling tests
class TestScraperErrorHandling:
    """Test error handling in scrapers."""

    @pytest.mark.asyncio
    async def test_invalid_cve_id(self):
        """Test handling of invalid CVE ID."""
        from src.utils.exceptions import CVEValidationException

        scraper = NVDScraper()

        with pytest.raises(CVEValidationException):
            await scraper.scrape_cve("INVALID-CVE")

    @pytest.mark.asyncio
    async def test_network_timeout(self):
        """Test handling of network timeout."""
        scraper = NVDScraper()
        scraper.timeout = 0.001  # Very short timeout

        # This should fail with timeout
        with pytest.raises(Exception):
            await scraper.scrape_cve("CVE-2023-TEST-0001")

    @pytest.mark.asyncio
    async def test_rate_limit_handling(self):
        """Test handling of rate limit responses."""
        scraper = NVDScraper()
        await scraper.init()

        # Mock a 429 response
        with patch.object(scraper, 'get', new_callable=AsyncMock) as mock_get:
            mock_response = AsyncMock()
            mock_response.status_code = 429
            mock_response.headers = {"Retry-After": "1"}
            mock_get.return_value = mock_response

            with pytest.raises(Exception):
                await scraper.scrape_cve("CVE-2023-TEST-0001")

        await scraper.close()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
