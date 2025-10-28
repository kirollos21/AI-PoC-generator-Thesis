"""
NVD (National Vulnerability Database) scraper.

This module provides a scraper for the NVD API 2.0 to fetch CVE data
including descriptions, severity scores, and references.
"""

from datetime import datetime
from typing import Any, Optional

from src.config.settings import settings
from src.data_ingestion.scrapers.base_scraper import BaseScraper
from src.utils.exceptions import DataParseException, NVDAPIException
from src.utils.logging import get_logger
from src.utils.validators import validate_cve_id

logger = get_logger(__name__)


class NVDScraper(BaseScraper):
    """
    Scraper for NVD API 2.0.

    Fetches CVE data from the National Vulnerability Database including
    descriptions, CVSS scores, affected products, and references.

    API Documentation: https://nvd.nist.gov/developers/vulnerabilities
    """

    NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, api_key: Optional[str] = None) -> None:
        """
        Initialize NVD scraper.

        Args:
            api_key: NVD API key (optional, but recommended for higher rate limits)
        """
        # With API key: 50 requests per 30 seconds
        # Without API key: 5 requests per 30 seconds
        rate_limit = 50.0 / 30.0 if api_key else 5.0 / 30.0

        super().__init__(
            rate_limit=rate_limit,
            timeout=settings.scraper.http_timeout,
            max_retries=settings.scraper.max_retries,
            retry_delay=settings.scraper.retry_delay,
        )

        self.api_key = api_key or settings.scraper.nvd_api_key
        self._add_api_key_to_headers()

    def _add_api_key_to_headers(self) -> None:
        """Add API key to request headers if available."""
        if self.api_key and self.client:
            self.client.headers["apiKey"] = self.api_key

    async def init(self) -> None:
        """Initialize HTTP client with API key header."""
        await super().init()
        self._add_api_key_to_headers()

    async def scrape_cve(self, cve_id: str) -> dict[str, Any]:
        """
        Scrape CVE data from NVD.

        Args:
            cve_id: CVE identifier (e.g., CVE-2023-12345)

        Returns:
            Dictionary containing normalized CVE data

        Raises:
            NVDAPIException: If API request fails
            DataParseException: If response parsing fails
        """
        # Validate CVE ID
        cve_id = validate_cve_id(cve_id)

        try:
            # Fetch from NVD API
            url = f"{self.NVD_API_BASE}?cveId={cve_id}"
            response = await self.get(url)
            data = response.json()

            logger.info("nvd_cve_fetched", cve_id=cve_id, status=response.status_code)

            # Parse response
            return self._parse_cve_response(data, cve_id)

        except Exception as e:
            logger.exception("nvd_scrape_failed", cve_id=cve_id, error=str(e))
            raise NVDAPIException(
                f"Failed to scrape CVE from NVD: {cve_id}",
                details={"cve_id": cve_id, "error": str(e)},
            )

    def _parse_cve_response(self, data: dict[str, Any], cve_id: str) -> dict[str, Any]:
        """
        Parse NVD API response into normalized format.

        Args:
            data: Raw API response
            cve_id: CVE identifier

        Returns:
            Normalized vulnerability data

        Raises:
            DataParseException: If parsing fails
        """
        try:
            # Check if CVE was found
            if data.get("resultsPerPage", 0) == 0:
                raise DataParseException(
                    f"CVE not found in NVD: {cve_id}",
                    details={"cve_id": cve_id},
                )

            # Get CVE item
            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                raise DataParseException(
                    f"No vulnerability data in response for {cve_id}",
                    details={"cve_id": cve_id},
                )

            cve_item = vulnerabilities[0].get("cve", {})

            # Extract basic information
            descriptions = cve_item.get("descriptions", [])
            english_desc = next(
                (d.get("value") for d in descriptions if d.get("lang") == "en"),
                None
            )

            # Extract CVSS metrics (prioritize v3.1 > v3.0 > v2.0)
            cvss_data = self._extract_cvss_data(cve_item.get("metrics", {}))

            # Extract CWE information
            weaknesses = cve_item.get("weaknesses", [])
            cwe_id, cwe_name = self._extract_cwe_data(weaknesses)

            # Extract affected products
            configurations = cve_item.get("configurations", [])
            affected_products = self._extract_affected_products(configurations)

            # Extract references
            references = self._extract_references(cve_item.get("references", []))

            # Build normalized data
            normalized_data = {
                "cve_id": cve_id,
                "summary": english_desc[:500] if english_desc else None,  # First 500 chars
                "description": english_desc,
                "vulnerability_type": self._classify_vulnerability_type(cwe_id, english_desc or ""),
                "cwe_id": cwe_id,
                "cwe_name": cwe_name,
                "cvss_version": cvss_data.get("version"),
                "cvss_score": cvss_data.get("score"),
                "cvss_vector": cvss_data.get("vector"),
                "severity": cvss_data.get("severity"),
                "affected_product": affected_products.get("primary_product"),
                "affected_vendor": affected_products.get("primary_vendor"),
                "affected_versions": affected_products.get("versions"),
                "references": references,
                "nvd_data": cve_item,  # Store complete raw data
                "published_date": self._parse_date(cve_item.get("published")),
                "last_modified_date": self._parse_date(cve_item.get("lastModified")),
            }

            logger.debug("nvd_data_parsed", cve_id=cve_id, severity=cvss_data.get("severity"))
            return normalized_data

        except DataParseException:
            raise
        except Exception as e:
            logger.exception("nvd_parse_failed", cve_id=cve_id, error=str(e))
            raise DataParseException(
                f"Failed to parse NVD response for {cve_id}",
                details={"cve_id": cve_id, "error": str(e)},
            )

    def _extract_cvss_data(self, metrics: dict[str, Any]) -> dict[str, Any]:
        """Extract CVSS data, prioritizing latest version."""
        # Try CVSS v3.1
        cvss_v31 = metrics.get("cvssMetricV31", [])
        if cvss_v31:
            cvss = cvss_v31[0].get("cvssData", {})
            return {
                "version": "3.1",
                "score": cvss.get("baseScore"),
                "vector": cvss.get("vectorString"),
                "severity": cvss.get("baseSeverity"),
            }

        # Try CVSS v3.0
        cvss_v30 = metrics.get("cvssMetricV30", [])
        if cvss_v30:
            cvss = cvss_v30[0].get("cvssData", {})
            return {
                "version": "3.0",
                "score": cvss.get("baseScore"),
                "vector": cvss.get("vectorString"),
                "severity": cvss.get("baseSeverity"),
            }

        # Fall back to CVSS v2
        cvss_v2 = metrics.get("cvssMetricV2", [])
        if cvss_v2:
            cvss = cvss_v2[0].get("cvssData", {})
            # Convert v2 score to severity
            score = cvss.get("baseScore", 0.0)
            severity = "LOW"
            if score >= 7.0:
                severity = "HIGH"
            elif score >= 4.0:
                severity = "MEDIUM"

            return {
                "version": "2.0",
                "score": score,
                "vector": cvss.get("vectorString"),
                "severity": severity,
            }

        return {
            "version": None,
            "score": None,
            "vector": None,
            "severity": None,
        }

    def _extract_cwe_data(self, weaknesses: list[dict[str, Any]]) -> tuple[Optional[str], Optional[str]]:
        """Extract CWE ID and name."""
        for weakness in weaknesses:
            descriptions = weakness.get("description", [])
            for desc in descriptions:
                if desc.get("lang") == "en":
                    value = desc.get("value", "")
                    if value.startswith("CWE-"):
                        # Extract CWE ID and name if available
                        cwe_id = value.split(":")[0] if ":" in value else value
                        cwe_name = value.split(":", 1)[1].strip() if ":" in value else None
                        return cwe_id, cwe_name

        return None, None

    def _extract_affected_products(self, configurations: list[dict[str, Any]]) -> dict[str, Any]:
        """Extract affected products and versions."""
        products = []
        vendors = []
        versions_list = []

        for config in configurations:
            nodes = config.get("nodes", [])
            for node in nodes:
                cpe_matches = node.get("cpeMatch", [])
                for cpe in cpe_matches:
                    if cpe.get("vulnerable", False):
                        cpe_uri = cpe.get("criteria", "")
                        # Parse CPE URI (cpe:2.3:a:vendor:product:version:...)
                        parts = cpe_uri.split(":")
                        if len(parts) >= 5:
                            vendor = parts[3]
                            product = parts[4]
                            version = parts[5] if len(parts) > 5 else "*"

                            if vendor != "*":
                                vendors.append(vendor)
                            if product != "*":
                                products.append(product)
                            if version != "*":
                                versions_list.append(version)

        return {
            "primary_vendor": vendors[0] if vendors else None,
            "primary_product": products[0] if products else None,
            "versions": list(set(versions_list)) if versions_list else None,
        }

    def _extract_references(self, references: list[dict[str, Any]]) -> dict[str, list[str]]:
        """Extract and categorize references."""
        categorized: dict[str, list[str]] = {
            "patches": [],
            "exploits": [],
            "advisories": [],
            "technical": [],
            "other": [],
        }

        for ref in references:
            url = ref.get("url", "")
            tags = ref.get("tags", [])

            # Categorize based on tags
            if "Patch" in tags or "Vendor Advisory" in tags:
                categorized["patches"].append(url)
            elif "Exploit" in tags:
                categorized["exploits"].append(url)
            elif "Third Party Advisory" in tags:
                categorized["advisories"].append(url)
            elif "Technical Description" in tags:
                categorized["technical"].append(url)
            else:
                categorized["other"].append(url)

        return categorized

    def _classify_vulnerability_type(self, cwe_id: Optional[str], description: str) -> Optional[str]:
        """Classify vulnerability type based on CWE and description."""
        if not cwe_id and not description:
            return None

        description_lower = description.lower()

        # SQL Injection
        if cwe_id in ["CWE-89", "CWE-564"] or "sql injection" in description_lower:
            return "SQLi"

        # Cross-Site Scripting
        if cwe_id in ["CWE-79", "CWE-80"] or "cross-site scripting" in description_lower or "xss" in description_lower:
            return "XSS"

        # Remote Code Execution
        if cwe_id in ["CWE-94", "CWE-78", "CWE-77"] or "remote code execution" in description_lower or "rce" in description_lower:
            return "RCE"

        # Command Injection
        if cwe_id in ["CWE-77", "CWE-78"] or "command injection" in description_lower:
            return "Command Injection"

        # Path Traversal
        if cwe_id in ["CWE-22", "CWE-23"] or "path traversal" in description_lower or "directory traversal" in description_lower:
            return "Path Traversal"

        # SSRF
        if cwe_id == "CWE-918" or "server-side request forgery" in description_lower or "ssrf" in description_lower:
            return "SSRF"

        # Deserialization
        if cwe_id == "CWE-502" or "deserialization" in description_lower:
            return "Deserialization"

        # XXE
        if cwe_id == "CWE-611" or "xml external entity" in description_lower or "xxe" in description_lower:
            return "XXE"

        # Authentication Bypass
        if cwe_id in ["CWE-287", "CWE-306"] or "authentication bypass" in description_lower:
            return "Authentication Bypass"

        # CSRF
        if cwe_id == "CWE-352" or "cross-site request forgery" in description_lower or "csrf" in description_lower:
            return "CSRF"

        # Default to CWE ID or "Unknown"
        return cwe_id or "Unknown"

    def _parse_date(self, date_str: Optional[str]) -> Optional[datetime]:
        """Parse ISO 8601 date string."""
        if not date_str:
            return None

        try:
            # NVD uses ISO 8601 format
            return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        except Exception as e:
            logger.warning("date_parse_failed", date_str=date_str, error=str(e))
            return None

    async def scrape(self, cve_id: str) -> dict[str, Any]:
        """
        Main scrape method (implements BaseScraper interface).

        Args:
            cve_id: CVE identifier

        Returns:
            Normalized vulnerability data
        """
        return await self.scrape_cve(cve_id)


# Example usage
async def example_usage() -> None:
    """Example usage of NVDScraper."""
    async with NVDScraper() as scraper:
        # Scrape a specific CVE
        data = await scraper.scrape_cve("CVE-2023-12345")

        print(f"CVE ID: {data['cve_id']}")
        print(f"Severity: {data['severity']}")
        print(f"CVSS Score: {data['cvss_score']}")
        print(f"Type: {data['vulnerability_type']}")
        print(f"Description: {data['description'][:200]}...")
