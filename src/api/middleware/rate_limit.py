"""
Rate limiting middleware.

Implements sliding window rate limiting per API key.
"""

import time
import structlog
from typing import Optional
from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware

from src.communication.redis_client import RedisClient

logger = structlog.get_logger(__name__)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Rate limiting middleware using sliding window algorithm.

    Features:
    - Per-API-key rate limiting
    - Sliding window algorithm
    - Rate limit headers in responses
    - Configurable limits
    """

    def __init__(
        self,
        app,
        redis_client: Optional[RedisClient] = None,
        default_limit: int = 100,
        window_seconds: int = 3600,
    ):
        """
        Initialize rate limiter.

        Args:
            app: FastAPI application
            redis_client: Redis client for storing counters
            default_limit: Default requests per window
            window_seconds: Time window in seconds (default: 1 hour)
        """
        super().__init__(app)
        self.redis_client = redis_client or RedisClient()
        self.default_limit = default_limit
        self.window_seconds = window_seconds
        self.logger = logger.bind(component="rate_limiter")

    async def dispatch(self, request: Request, call_next):
        """
        Process request and enforce rate limit.

        Args:
            request: Incoming request
            call_next: Next middleware/handler

        Returns:
            Response with rate limit headers

        Raises:
            HTTPException: If rate limit exceeded
        """
        # Skip rate limiting for health checks and docs
        if request.url.path in ["/health", "/health/live", "/health/ready", "/docs", "/openapi.json"]:
            return await call_next(request)

        # Get API key from header
        api_key = request.headers.get("X-API-Key")

        # Use IP address if no API key
        identifier = api_key if api_key else request.client.host

        # Check rate limit
        is_allowed, remaining, reset_time = await self._check_rate_limit(
            identifier
        )

        if not is_allowed:
            # Rate limit exceeded
            self.logger.warning(
                "rate_limit_exceeded",
                identifier=identifier[:10] + "..." if len(identifier) > 10 else identifier,
                path=request.url.path,
            )

            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please try again later.",
                headers={
                    "X-RateLimit-Limit": str(self.default_limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(reset_time),
                    "Retry-After": str(int(reset_time - time.time())),
                },
            )

        # Process request
        response = await call_next(request)

        # Add rate limit headers to response
        response.headers["X-RateLimit-Limit"] = str(self.default_limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(reset_time)

        return response

    async def _check_rate_limit(
        self, identifier: str
    ) -> tuple[bool, int, int]:
        """
        Check if request is within rate limit.

        Uses sliding window algorithm with Redis sorted sets.

        Args:
            identifier: API key or IP address

        Returns:
            Tuple of (is_allowed, remaining_requests, reset_timestamp)
        """
        now = time.time()
        window_start = now - self.window_seconds

        # Redis key for this identifier
        key = f"rate_limit:{identifier}"

        try:
            # Remove old entries (outside window)
            await self.redis_client._async_client.zremrangebyscore(
                key, 0, window_start
            )

            # Count requests in current window
            request_count = await self.redis_client._async_client.zcard(key)

            # Check if limit exceeded
            if request_count >= self.default_limit:
                # Get oldest request timestamp for reset time
                oldest = await self.redis_client._async_client.zrange(
                    key, 0, 0, withscores=True
                )
                reset_time = int(oldest[0][1] + self.window_seconds) if oldest else int(now + self.window_seconds)

                return False, 0, reset_time

            # Add current request
            await self.redis_client._async_client.zadd(
                key, {str(now): now}
            )

            # Set expiry on key
            await self.redis_client._async_client.expire(
                key, self.window_seconds
            )

            # Calculate remaining requests and reset time
            remaining = self.default_limit - (request_count + 1)
            reset_time = int(now + self.window_seconds)

            return True, remaining, reset_time

        except Exception as e:
            # If Redis fails, allow request (fail open)
            self.logger.error(
                "rate_limit_check_failed",
                error=str(e),
                exc_info=True,
            )
            return True, self.default_limit, int(now + self.window_seconds)


class RateLimiter:
    """
    Simple rate limiter decorator for individual endpoints.

    Usage:
        rate_limiter = RateLimiter(limit=10, window=60)

        @app.get("/endpoint")
        async def endpoint(request: Request):
            await rate_limiter.check(request)
            ...
    """

    def __init__(
        self,
        limit: int,
        window: int = 60,
        redis_client: Optional[RedisClient] = None,
    ):
        """
        Initialize rate limiter.

        Args:
            limit: Maximum requests per window
            window: Time window in seconds
            redis_client: Redis client
        """
        self.limit = limit
        self.window = window
        self.redis_client = redis_client or RedisClient()

    async def check(self, request: Request, identifier: Optional[str] = None):
        """
        Check rate limit for request.

        Args:
            request: FastAPI request
            identifier: Custom identifier (defaults to API key or IP)

        Raises:
            HTTPException: If rate limit exceeded
        """
        if identifier is None:
            api_key = request.headers.get("X-API-Key")
            identifier = api_key if api_key else request.client.host

        now = time.time()
        window_start = now - self.window
        key = f"rate_limit:endpoint:{identifier}:{request.url.path}"

        # Remove old entries
        await self.redis_client._async_client.zremrangebyscore(
            key, 0, window_start
        )

        # Count requests
        request_count = await self.redis_client._async_client.zcard(key)

        if request_count >= self.limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded for this endpoint. Limit: {self.limit} requests per {self.window}s",
            )

        # Add request
        await self.redis_client._async_client.zadd(key, {str(now): now})
        await self.redis_client._async_client.expire(key, self.window)
