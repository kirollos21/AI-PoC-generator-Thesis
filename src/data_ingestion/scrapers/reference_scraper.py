"""
Reference scraper for vendor advisories and documentation.

This module provides a scraper for reference URLs including
vendor advisories, security bulletins, and technical documentation.
Uses Playwright for JavaScript-heavy sites and BeautifulSoup for static content.
"""

from typing import Any, Optional
from urllib.parse import urlparse

from bs4 import BeautifulSoup
from playwright.async_api import async_playwright, Browser, Page, TimeoutError as PlaywrightTimeout

from src.config.settings import settings
from src.data_ingestion.scrapers.base_scraper import BaseScraper
from src.utils.exceptions import ScraperException
from src.utils.logging import get_logger
from src.utils.validators import validate_url

logger = get_logger(__name__)


class ReferenceScraper(BaseScraper):
    """
    Scraper for reference URLs (vendor advisories, documentation, etc.).

    Uses both static scraping (BeautifulSoup) and dynamic scraping (Playwright)
    depending on the site requirements.
    """

    def __init__(self) -> None:
        """Initialize reference scraper."""
        super().__init__(
            rate_limit=2.0,  # Conservative rate limit for general websites
            timeout=settings.scraper.page_load_timeout,
            max_retries=settings.scraper.max_retries,
            retry_delay=settings.scraper.retry_delay,
        )

        self.browser: Optional[Browser] = None
        self.playwright = None

    async def init(self) -> None:
        """Initialize HTTP client and Playwright browser."""
        await super().init()

        # Initialize Playwright
        try:
            self.playwright = await async_playwright().start()
            self.browser = await self.playwright.chromium.launch(
                headless=True,
                args=["--disable-blink-features=AutomationControlled"],
            )
            logger.info("playwright_browser_launched")
        except Exception as e:
            logger.warning("playwright_init_failed", error=str(e))
            # Continue without Playwright - will fall back to static scraping

    async def close(self) -> None:
        """Close browser and HTTP client."""
        if self.browser:
            await self.browser.close()
            self.browser = None

        if self.playwright:
            await self.playwright.stop()
            self.playwright = None

        await super().close()

    async def scrape_reference(
        self,
        url: str,
        use_playwright: bool = False,
    ) -> dict[str, Any]:
        """
        Scrape reference URL for vulnerability information.

        Args:
            url: URL to scrape
            use_playwright: Force use of Playwright for JavaScript-heavy sites

        Returns:
            Dictionary containing scraped data

        Raises:
            ScraperException: If scraping fails
        """
        url = validate_url(url)

        try:
            # Determine if we need JavaScript rendering
            needs_js = use_playwright or self._needs_javascript(url)

            if needs_js and self.browser:
                return await self._scrape_with_playwright(url)
            else:
                return await self._scrape_static(url)

        except Exception as e:
            logger.exception("reference_scrape_failed", url=url, error=str(e))
            raise ScraperException(
                f"Failed to scrape reference URL: {url}",
                details={"url": url, "error": str(e)},
            )

    def _needs_javascript(self, url: str) -> bool:
        """Determine if URL likely needs JavaScript rendering."""
        # Domains known to require JavaScript
        js_domains = [
            "atlassian.net",
            "jira.",
            "confluence.",
            "medium.com",
            "docs.microsoft.com",
        ]

        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        return any(js_domain in domain for js_domain in js_domains)

    async def _scrape_static(self, url: str) -> dict[str, Any]:
        """Scrape URL using static HTTP request and BeautifulSoup."""
        try:
            response = await self.get(url)
            html = response.text

            soup = BeautifulSoup(html, "lxml")

            # Extract metadata
            title = soup.find("title")
            title_text = title.get_text(strip=True) if title else None

            # Remove script and style elements
            for script in soup(["script", "style"]):
                script.decompose()

            # Extract main content
            # Try common content containers
            content = None
            for selector in ["article", "main", ".content", "#content", ".post", ".advisory"]:
                element = soup.select_one(selector)
                if element:
                    content = element.get_text(strip=True, separator="\n")
                    break

            # Fall back to body if no content container found
            if not content:
                body = soup.find("body")
                content = body.get_text(strip=True, separator="\n") if body else html

            # Extract links
            links = [a.get("href") for a in soup.find_all("a", href=True)]
            external_links = [
                link for link in links
                if link.startswith(("http://", "https://"))
            ]

            # Extract code blocks
            code_blocks = []
            for code in soup.find_all(["code", "pre"]):
                code_text = code.get_text(strip=True)
                if code_text:
                    code_blocks.append(code_text)

            logger.debug("static_scrape_complete", url=url, content_length=len(content))

            return {
                "url": url,
                "title": title_text,
                "content": content[:10000],  # Limit content size
                "links": external_links[:50],  # Limit links
                "code_blocks": code_blocks[:10],  # Limit code blocks
                "scrape_method": "static",
            }

        except Exception as e:
            logger.exception("static_scrape_failed", url=url, error=str(e))
            raise

    async def _scrape_with_playwright(self, url: str) -> dict[str, Any]:
        """Scrape URL using Playwright for JavaScript rendering."""
        if not self.browser:
            raise ScraperException(
                "Playwright browser not available",
                details={"url": url},
            )

        page: Optional[Page] = None

        try:
            # Create new page
            page = await self.browser.new_page(
                user_agent=settings.scraper.user_agent,
            )

            # Set viewport
            await page.set_viewport_size({"width": 1280, "height": 720})

            # Navigate to URL
            try:
                await page.goto(
                    url,
                    wait_until="networkidle",
                    timeout=self.timeout * 1000,  # Convert to milliseconds
                )
            except PlaywrightTimeout:
                logger.warning("page_load_timeout", url=url)
                # Continue with partial content

            # Wait for content to render
            try:
                await page.wait_for_selector("body", timeout=5000)
            except PlaywrightTimeout:
                pass

            # Extract content using JavaScript
            content_data = await page.evaluate("""
                () => {
                    // Get title
                    const title = document.title;

                    // Get main content
                    const selectors = ['article', 'main', '.content', '#content', '.post', '.advisory'];
                    let content = '';
                    for (const selector of selectors) {
                        const element = document.querySelector(selector);
                        if (element) {
                            content = element.innerText;
                            break;
                        }
                    }
                    if (!content) {
                        content = document.body.innerText;
                    }

                    // Get links
                    const links = Array.from(document.querySelectorAll('a[href]'))
                        .map(a => a.href)
                        .filter(href => href.startsWith('http'));

                    // Get code blocks
                    const codeBlocks = Array.from(document.querySelectorAll('code, pre'))
                        .map(el => el.innerText)
                        .filter(text => text.length > 0);

                    return {
                        title,
                        content,
                        links: [...new Set(links)].slice(0, 50),
                        codeBlocks: codeBlocks.slice(0, 10)
                    };
                }
            """)

            # Take screenshot (optional, for debugging)
            # screenshot = await page.screenshot(full_page=False)

            logger.debug("playwright_scrape_complete", url=url, content_length=len(content_data.get("content", "")))

            return {
                "url": url,
                "title": content_data.get("title"),
                "content": content_data.get("content", "")[:10000],
                "links": content_data.get("links", []),
                "code_blocks": content_data.get("codeBlocks", []),
                "scrape_method": "playwright",
            }

        except Exception as e:
            logger.exception("playwright_scrape_failed", url=url, error=str(e))
            raise

        finally:
            if page:
                await page.close()

    async def extract_vulnerability_info(self, scraped_data: dict[str, Any]) -> dict[str, Any]:
        """
        Extract vulnerability-specific information from scraped data.

        Args:
            scraped_data: Data from scrape_reference

        Returns:
            Dictionary with extracted vulnerability information
        """
        content_raw = scraped_data.get("content", "")
        title_raw = scraped_data.get("title") or ""
        content = content_raw.lower()
        title = title_raw.lower()

        # Extract CVE IDs from original (non-lowercased) text to preserve case.
        import re
        cve_pattern = re.compile(r"CVE-\d{4}-[A-Z0-9][A-Z0-9-]*", re.IGNORECASE)
        raw_cves = cve_pattern.findall(content_raw + " " + title_raw)
        cves_found = list({c.upper() for c in raw_cves})

        # Check for patch/fix information
        has_patch = any(
            keyword in content
            for keyword in ["patch", "fix", "update", "remediation", "mitigation"]
        )

        # Check for exploit information
        has_exploit = any(
            keyword in content
            for keyword in ["exploit", "poc", "proof of concept", "vulnerable code"]
        )

        # Extract version information
        version_pattern = re.compile(r"version\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
        versions_found = list(set(version_pattern.findall(content)))

        return {
            "cves_mentioned": cves_found,
            "has_patch_info": has_patch,
            "has_exploit_info": has_exploit,
            "versions_mentioned": versions_found[:10],
            "url": scraped_data.get("url"),
            "title": scraped_data.get("title"),
        }

    async def scrape(self, url: str, **kwargs: Any) -> dict[str, Any]:
        """
        Main scrape method (implements BaseScraper interface).

        Args:
            url: URL to scrape
            **kwargs: Additional arguments (use_playwright, etc.)

        Returns:
            Scraped data
        """
        return await self.scrape_reference(url, **kwargs)


# Example usage
async def example_usage() -> None:
    """Example usage of ReferenceScraper."""
    async with ReferenceScraper() as scraper:
        # Scrape a static page
        data = await scraper.scrape_reference("https://example.com/security-advisory")
        print(f"Title: {data['title']}")
        print(f"Method: {data['scrape_method']}")
        print(f"Content length: {len(data['content'])}")

        # Extract vulnerability info
        vuln_info = await scraper.extract_vulnerability_info(data)
        print(f"CVEs found: {vuln_info['cves_mentioned']}")
        print(f"Has patch: {vuln_info['has_patch_info']}")

        # Scrape with Playwright for JS-heavy site
        data_js = await scraper.scrape_reference(
            "https://example.atlassian.net/browse/VULN-123",
            use_playwright=True,
        )
        print(f"Scraped with: {data_js['scrape_method']}")
