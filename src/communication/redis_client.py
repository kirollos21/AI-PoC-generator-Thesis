"""
Redis client for caching and message queue.

This module provides Redis connectivity for both caching frequently
accessed data and message queue operations for agent communication.
"""

import json
from typing import Any, Optional

import redis.asyncio as aioredis
from redis import Redis
from redis.exceptions import RedisError

from src.config.settings import settings
from src.utils.exceptions import RedisException
from src.utils.logging import get_logger

logger = get_logger(__name__)


class RedisClient:
    """
    Redis client for caching and messaging.

    Provides both synchronous and asynchronous Redis operations
    with automatic serialization and deserialization.
    """

    def __init__(self) -> None:
        """Initialize Redis client."""
        self._sync_client: Optional[Redis] = None
        self._async_client: Optional[aioredis.Redis] = None
        self._initialized = False

    def init(self) -> None:
        """Initialize synchronous Redis connection."""
        if self._sync_client:
            logger.warning("redis_already_initialized", operation="init")
            return

        try:
            redis_config = {
                "host": settings.redis.host,
                "port": settings.redis.port,
                "db": settings.redis.db,
                "decode_responses": True,
                "socket_timeout": 5,
                "socket_connect_timeout": 5,
                "socket_keepalive": True,
                "health_check_interval": 30,
            }

            # Only add password if it's configured
            if settings.redis.password:
                redis_config["password"] = settings.redis.password

            self._sync_client = Redis(**redis_config)

            # Test connection
            self._sync_client.ping()
            self._initialized = True
            logger.info("redis_initialized", host=settings.redis.host)

        except Exception as e:
            logger.exception("redis_initialization_failed", error=str(e))
            raise RedisException(
                "Failed to initialize Redis connection",
                details={"error": str(e), "host": settings.redis.host},
            )

    async def init_async(self) -> None:
        """Initialize asynchronous Redis connection."""
        if self._async_client:
            logger.warning("async_redis_already_initialized", operation="init_async")
            return

        try:
            self._async_client = await aioredis.from_url(
                settings.redis.url,
                encoding="utf-8",
                decode_responses=True,
                socket_timeout=5,
                socket_connect_timeout=5,
                socket_keepalive=True,
                health_check_interval=30,
            )

            # Test connection
            await self._async_client.ping()
            logger.info("async_redis_initialized", host=settings.redis.host)

        except Exception as e:
            logger.exception("async_redis_initialization_failed", error=str(e))
            raise RedisException(
                "Failed to initialize async Redis connection",
                details={"error": str(e), "host": settings.redis.host},
            )

    def get(self, key: str) -> Optional[Any]:
        """
        Get value from cache.

        Args:
            key: Cache key

        Returns:
            Cached value or None if not found
        """
        if not self._sync_client:
            raise RedisException("Redis not initialized. Call init() first.")

        try:
            value = self._sync_client.get(key)
            if value:
                logger.debug("cache_hit", key=key)
                return json.loads(value)
            else:
                logger.debug("cache_miss", key=key)
                return None

        except RedisError as e:
            logger.error("redis_get_failed", key=key, error=str(e))
            return None

    async def get_async(self, key: str) -> Optional[Any]:
        """
        Get value from cache (async).

        Args:
            key: Cache key

        Returns:
            Cached value or None if not found
        """
        if not self._async_client:
            raise RedisException("Async Redis not initialized. Call init_async() first.")

        try:
            value = await self._async_client.get(key)
            if value:
                logger.debug("cache_hit", key=key)
                return json.loads(value)
            else:
                logger.debug("cache_miss", key=key)
                return None

        except RedisError as e:
            logger.error("async_redis_get_failed", key=key, error=str(e))
            return None

    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        """
        Set value in cache.

        Args:
            key: Cache key
            value: Value to cache (will be JSON serialized)
            ttl: Time to live in seconds (None for no expiration)

        Returns:
            True if successful, False otherwise
        """
        if not self._sync_client:
            raise RedisException("Redis not initialized. Call init() first.")

        try:
            serialized = json.dumps(value)
            if ttl:
                self._sync_client.setex(key, ttl, serialized)
            else:
                self._sync_client.set(key, serialized)

            logger.debug("cache_set", key=key, ttl=ttl)
            return True

        except (RedisError, TypeError, ValueError) as e:
            logger.error("redis_set_failed", key=key, error=str(e))
            return False

    async def set_async(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        """
        Set value in cache (async).

        Args:
            key: Cache key
            value: Value to cache (will be JSON serialized)
            ttl: Time to live in seconds (None for no expiration)

        Returns:
            True if successful, False otherwise
        """
        if not self._async_client:
            raise RedisException("Async Redis not initialized. Call init_async() first.")

        try:
            serialized = json.dumps(value)
            if ttl:
                await self._async_client.setex(key, ttl, serialized)
            else:
                await self._async_client.set(key, serialized)

            logger.debug("cache_set", key=key, ttl=ttl)
            return True

        except (RedisError, TypeError, ValueError) as e:
            logger.error("async_redis_set_failed", key=key, error=str(e))
            return False

    def delete(self, key: str) -> bool:
        """
        Delete key from cache.

        Args:
            key: Cache key

        Returns:
            True if key was deleted, False otherwise
        """
        if not self._sync_client:
            raise RedisException("Redis not initialized. Call init() first.")

        try:
            deleted = self._sync_client.delete(key) > 0
            if deleted:
                logger.debug("cache_key_deleted", key=key)
            return deleted

        except RedisError as e:
            logger.error("redis_delete_failed", key=key, error=str(e))
            return False

    async def delete_async(self, key: str) -> bool:
        """
        Delete key from cache (async).

        Args:
            key: Cache key

        Returns:
            True if key was deleted, False otherwise
        """
        if not self._async_client:
            raise RedisException("Async Redis not initialized. Call init_async() first.")

        try:
            deleted = await self._async_client.delete(key) > 0
            if deleted:
                logger.debug("cache_key_deleted", key=key)
            return deleted

        except RedisError as e:
            logger.error("async_redis_delete_failed", key=key, error=str(e))
            return False

    def exists(self, key: str) -> bool:
        """
        Check if key exists in cache.

        Args:
            key: Cache key

        Returns:
            True if key exists, False otherwise
        """
        if not self._sync_client:
            raise RedisException("Redis not initialized. Call init() first.")

        try:
            return self._sync_client.exists(key) > 0

        except RedisError as e:
            logger.error("redis_exists_failed", key=key, error=str(e))
            return False

    async def exists_async(self, key: str) -> bool:
        """
        Check if key exists in cache (async).

        Args:
            key: Cache key

        Returns:
            True if key exists, False otherwise
        """
        if not self._async_client:
            raise RedisException("Async Redis not initialized. Call init_async() first.")

        try:
            return await self._async_client.exists(key) > 0

        except RedisError as e:
            logger.error("async_redis_exists_failed", key=key, error=str(e))
            return False

    def clear(self, pattern: str = "*") -> int:
        """
        Clear keys matching pattern.

        Args:
            pattern: Key pattern (default: all keys)

        Returns:
            Number of keys deleted
        """
        if not self._sync_client:
            raise RedisException("Redis not initialized. Call init() first.")

        try:
            keys = self._sync_client.keys(pattern)
            if keys:
                deleted = self._sync_client.delete(*keys)
                logger.info("cache_cleared", pattern=pattern, count=deleted)
                return deleted
            return 0

        except RedisError as e:
            logger.error("redis_clear_failed", pattern=pattern, error=str(e))
            return 0

    async def clear_async(self, pattern: str = "*") -> int:
        """
        Clear keys matching pattern (async).

        Args:
            pattern: Key pattern (default: all keys)

        Returns:
            Number of keys deleted
        """
        if not self._async_client:
            raise RedisException("Async Redis not initialized. Call init_async() first.")

        try:
            keys = await self._async_client.keys(pattern)
            if keys:
                deleted = await self._async_client.delete(*keys)
                logger.info("cache_cleared", pattern=pattern, count=deleted)
                return deleted
            return 0

        except RedisError as e:
            logger.error("async_redis_clear_failed", pattern=pattern, error=str(e))
            return 0

    def close(self) -> None:
        """Close Redis connection."""
        if self._sync_client:
            self._sync_client.close()
            self._sync_client = None
            self._initialized = False
            logger.info("redis_connection_closed")

    async def close_async(self) -> None:
        """Close async Redis connection."""
        if self._async_client:
            await self._async_client.close()
            self._async_client = None
            logger.info("async_redis_connection_closed")

    def health_check(self) -> bool:
        """
        Check Redis connection health.

        Returns:
            True if connection is healthy, False otherwise
        """
        if not self._sync_client:
            return False

        try:
            self._sync_client.ping()
            return True

        except RedisError as e:
            logger.error("redis_health_check_failed", error=str(e))
            return False

    async def health_check_async(self) -> bool:
        """
        Check async Redis connection health.

        Returns:
            True if connection is healthy, False otherwise
        """
        if not self._async_client:
            return False

        try:
            await self._async_client.ping()
            return True

        except RedisError as e:
            logger.error("async_redis_health_check_failed", error=str(e))
            return False


# Global Redis client instance
redis_client = RedisClient()


# Cache key helpers
def get_cve_cache_key(cve_id: str) -> str:
    """Get cache key for CVE data."""
    return f"cve:{cve_id}"


def get_source_code_cache_key(cve_id: str) -> str:
    """Get cache key for source code data."""
    return f"source_code:{cve_id}"


def get_exploit_cache_key(cve_id: str, attempt: int) -> str:
    """Get cache key for exploit attempt."""
    return f"exploit:{cve_id}:attempt:{attempt}"


# Default TTLs (in seconds)
CVE_CACHE_TTL = 86400  # 24 hours
SOURCE_CODE_CACHE_TTL = 3600  # 1 hour
EXPLOIT_CACHE_TTL = 1800  # 30 minutes
