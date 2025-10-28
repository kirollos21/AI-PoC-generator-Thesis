"""
Base scraper class for all data scrapers.

This module provides a base class with common functionality
for all scrapers including rate limiting, retries, and error handling.
"""

import asyncio
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Any, Optional

import httpx

from src.config.settings import settings
from src.utils.exceptions import RateLimitException, ScraperException
from src.utils.logging import get_logger

logger = get_logger(__name__)


class RateLimiter:
    """Simple rate limiter for API requests."""

    def __init__(self, requests_per_second: float) -> None:
        """
        Initialize rate limiter.

        Args:
            requests_per_second: Maximum requests per second
        """
        self.requests_per_second = requests_per_second
        self.min_interval = 1.0 / requests_per_second if requests_per_second > 0 else 0
        self.last_request_time: Optional[datetime] = None

    async def acquire(self) -> None:
        """Wait until next request is allowed."""
        if self.last_request_time:
            elapsed = (datetime.now() - self.last_request_time).total_seconds()
            if elapsed < self.min_interval:
                wait_time = self.min_interval - elapsed
                logger.debug("rate_limit_wait", wait_seconds=wait_time)
                await asyncio.sleep(wait_time)

        self.last_request_time = datetime.now()


class BaseScraper(ABC):
    """
    Base class for all scrapers.

    Provides common functionality including:
    - HTTP client with retries
    - Rate limiting
    - Error handling
    - Logging
    """

    def __init__(
        self,
        rate_limit: float = 5.0,
        timeout: int = 30,
        max_retries: int = 3,
        retry_delay: float = 2.0,
    ) -> None:
        """
        Initialize base scraper.

        Args:
            rate_limit: Requests per second
            timeout: HTTP request timeout in seconds
            max_retries: Maximum retry attempts
            retry_delay: Initial retry delay in seconds
        """
        self.rate_limiter = RateLimiter(rate_limit)
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_delay = retry_delay

        self.client: Optional[httpx.AsyncClient] = None
        self._initialized = False

    async def init(self) -> None:
        """Initialize HTTP client."""
        if self._initialized:
            return

        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout),
            headers={"User-Agent": settings.scraper.user_agent},
            follow_redirects=True,
        )
        self._initialized = True
        logger.info(f"{self.__class__.__name__}_initialized")

    async def close(self) -> None:
        """Close HTTP client."""
        if self.client:
            await self.client.aclose()
            self.client = None
            self._initialized = False
            logger.info(f"{self.__class__.__name__}_closed")

    async def _make_request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        """
        Make HTTP request with rate limiting and retries.

        Args:
            method: HTTP method (GET, POST, etc.)
            url: Request URL
            **kwargs: Additional arguments for httpx request

        Returns:
            HTTP response

        Raises:
            ScraperException: If request fails after retries
            RateLimitException: If rate limited by API
        """
        if not self.client:
            raise ScraperException("Scraper not initialized. Call init() first.")

        for attempt in range(self.max_retries):
            try:
                # Apply rate limiting
                await self.rate_limiter.acquire()

                # Make request
                response = await self.client.request(method, url, **kwargs)

                # Check for rate limiting
                if response.status_code == 429:
                    retry_after = int(response.headers.get("Retry-After", self.retry_delay * (2 ** attempt)))
                    logger.warning(
                        "rate_limited_by_api",
                        url=url,
                        retry_after=retry_after,
                        attempt=attempt + 1,
                    )
                    if attempt < self.max_retries - 1:
                        await asyncio.sleep(retry_after)
                        continue
                    else:
                        raise RateLimitException(
                            "Rate limited by API",
                            details={"url": url, "retry_after": retry_after},
                        )

                # Raise for HTTP errors
                response.raise_for_status()

                logger.debug("request_successful", method=method, url=url, status=response.status_code)
                return response

            except httpx.HTTPStatusError as e:
                logger.error(
                    "http_error",
                    method=method,
                    url=url,
                    status=e.response.status_code,
                    attempt=attempt + 1,
                )
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(self.retry_delay * (2 ** attempt))
                    continue
                else:
                    raise ScraperException(
                        f"HTTP error: {e.response.status_code}",
                        details={"url": url, "status_code": e.response.status_code},
                    )

            except httpx.TimeoutException:
                logger.error("request_timeout", method=method, url=url, attempt=attempt + 1)
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(self.retry_delay * (2 ** attempt))
                    continue
                else:
                    raise ScraperException(
                        "Request timeout",
                        details={"url": url, "timeout": self.timeout},
                    )

            except httpx.RequestError as e:
                logger.error("request_error", method=method, url=url, error=str(e), attempt=attempt + 1)
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(self.retry_delay * (2 ** attempt))
                    continue
                else:
                    raise ScraperException(
                        f"Request error: {str(e)}",
                        details={"url": url, "error": str(e)},
                    )

        # Should never reach here due to raises above, but for type safety
        raise ScraperException("Request failed after all retries", details={"url": url})

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        """Make GET request."""
        return await self._make_request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        """Make POST request."""
        return await self._make_request("POST", url, **kwargs)

    @abstractmethod
    async def scrape(self, *args: Any, **kwargs: Any) -> Any:
        """
        Scrape data. Must be implemented by subclasses.

        Returns:
            Scraped data
        """
        pass

    async def __aenter__(self) -> "BaseScraper":
        """Async context manager entry."""
        await self.init()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Async context manager exit."""
        await self.close()
